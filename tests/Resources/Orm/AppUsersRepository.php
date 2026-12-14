<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Nextras\Orm\Repository\Repository;


/**
 * @extends Repository<AppUser>
 */
final class AppUsersRepository extends Repository
{
	public static function getEntityClassNames(): array
	{
		return [AppUser::class];
	}
}

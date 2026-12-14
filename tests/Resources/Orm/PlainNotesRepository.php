<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Nextras\Orm\Repository\Repository;


/**
 * @extends Repository<PlainNote>
 */
final class PlainNotesRepository extends Repository
{
	public static function getEntityClassNames(): array
	{
		return [PlainNote::class];
	}
}

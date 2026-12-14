<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Nextras\Orm\Repository\Repository;


/**
 * @extends Repository<Note>
 */
final class NotesRepository extends Repository
{
	public static function getEntityClassNames(): array
	{
		return [Note::class];
	}
}
